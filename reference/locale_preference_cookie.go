package reference

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	"github.com/faustbrian/go-identity/i18n"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const (
	maximumLocaleCookieWire    = 1024
	maximumLocaleCookieAge     = 30 * 24 * time.Hour
	maximumLocaleCookieRead    = 250 * time.Millisecond
	localeCookieTimestampsSize = 16
)

// LocalePreferenceCookieConfiguration selects the optional host-only browser
// language hint. Namespace is an explicit deployment label and KeyReference
// identifies a dedicated key in the graph's envelope provider. MaximumAge is
// whole seconds between one second and 30 days. Changing namespace, key or
// notice invalidates existing hints; no key/notice extension occurs on read.
type LocalePreferenceCookieConfiguration struct {
	KeyReference string
	Namespace    string
	MaximumAge   time.Duration
}

type localePreferenceCookie struct {
	config    LocalePreferenceCookieConfiguration
	notice    uint64
	supported []i18n.Locale
	clock     clock.Clock
	crypto    *envelope.Service
}

func newLocalePreferenceCookie(c LocalePreferenceCookieConfiguration, notice uint64, supported []i18n.Locale, source clock.Clock, crypto *envelope.Service) (*localePreferenceCookie, error) {
	if !localeCookieLabel(c.KeyReference) || !localeCookieLabel(c.Namespace) || notice == 0 || len(supported) == 0 || source == nil || crypto == nil ||
		c.MaximumAge < time.Second || c.MaximumAge > maximumLocaleCookieAge || c.MaximumAge%time.Second != 0 {
		return nil, identity.InvalidInputError{Field: "reference_locale_cookie"}
	}
	return &localePreferenceCookie{config: c, notice: notice, supported: slices.Clone(supported), clock: source, crypto: crypto}, nil
}

func localeCookieLabel(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i := range len(value) {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// IssueLocaleCookie prepares the selected graph's non-authoritative language
// cookie after the caller presents the current notice and obtains the user's
// choice. The trusted caller supplies the effective HTTPS origin of a selected
// tenant and owns HTTP delivery. This does not read or authenticate an account,
// save a durable preference, add a route, or infer consent from configuration.
func (f FeatureSet) IssueLocaleCookie(ctx context.Context, tenant identity.TenantID, origin identityhttp.Origin, locale i18n.Locale, acceptedNotice uint64) (http.Cookie, error) {
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return http.Cookie{}, err
	}
	defer done()
	selected := f.state.features.localePreferences
	if selected == nil || selected.cookie == nil || f.state.tenants[string(tenant)] == nil {
		return http.Cookie{}, identity.UnavailableError{}
	}
	return selected.cookie.issue(work, tenant, origin, locale, acceptedNotice)
}

// LocaleCookieDeletion returns host-only expiration attributes. It works after
// disabling the feature and deletes no durable account preference.
func LocaleCookieDeletion() http.Cookie {
	cookie := localeCookieAttributes() // #nosec G124 -- localeCookieAttributes sets Secure, HttpOnly and SameSite=Lax.
	cookie.Expires = time.Unix(1, 0).UTC()
	cookie.MaxAge = -1
	return cookie
}

func localeCookieAttributes() http.Cookie {
	return http.Cookie{Name: emailhttp.AddressLocaleCookieName, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func (c *localePreferenceCookie) binding(tenant identity.TenantID, origin identityhttp.Origin) (envelope.Context, error) {
	if len(tenant) == 0 || len(tenant) > 128 || len(origin) > 512 {
		return envelope.Context{}, identity.InvalidInputError{Field: "reference_locale_cookie"}
	}
	u, err := url.Parse(string(origin))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.ForceQuery || u.RawQuery != "" ||
		u.Fragment != "" || u.Port() == "443" || strings.ToLower(u.Host) != u.Host || u.String() != string(origin) {
		return envelope.Context{}, identity.InvalidInputError{Field: "reference_locale_cookie"}
	}
	return envelope.NewContext(map[string]string{
		"purpose": "identity.reference.locale-cookie.v1", "deployment": c.config.Namespace,
		"tenant": string(tenant), "origin": string(origin), "notice": strconv.FormatUint(c.notice, 10),
	})
}

func (c *localePreferenceCookie) issue(ctx context.Context, tenant identity.TenantID, origin identityhttp.Origin, locale i18n.Locale, acceptedNotice uint64) (http.Cookie, error) {
	if acceptedNotice != c.notice || !slices.Contains(c.supported, locale) {
		return http.Cookie{}, identity.InvalidInputError{Field: "reference_locale_cookie"}
	}
	aad, err := c.binding(tenant, origin)
	if err != nil {
		return http.Cookie{}, err
	}
	issued := c.clock.Now().UTC().Truncate(time.Second)
	expires := issued.Add(c.config.MaximumAge)
	if issued.Unix() <= 0 || expires.UTC().Year() > 9999 {
		return http.Cookie{}, identity.UnavailableError{}
	}
	payload := binary.BigEndian.AppendUint64(nil, uint64(issued.Unix()))     // #nosec G115 -- issued is the current clock time, after the Unix epoch.
	payload = binary.BigEndian.AppendUint64(payload, uint64(expires.Unix())) // #nosec G115 -- expires follows issued, after the Unix epoch.
	payload = append(payload, locale...)
	defer clear(payload)
	sealed, err := c.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: payload, KeyReference: c.config.KeyReference, Context: aad})
	if err != nil || sealed.KeyReference() != c.config.KeyReference {
		return http.Cookie{}, identity.UnavailableError{}
	}
	wire, err := sealed.MarshalBinary()
	defer clear(wire)
	if err != nil || base64.RawURLEncoding.EncodedLen(len(wire)) > maximumLocaleCookieWire {
		return http.Cookie{}, identity.UnavailableError{}
	}
	if err := ctx.Err(); err != nil {
		return http.Cookie{}, err
	}
	cookie := localeCookieAttributes() // #nosec G124 -- localeCookieAttributes sets Secure, HttpOnly and SameSite=Lax.
	cookie.Value = base64.RawURLEncoding.EncodeToString(wire)
	cookie.Expires, cookie.MaxAge = expires, int(c.config.MaximumAge/time.Second)
	return cookie, nil
}

func (c *localePreferenceCookie) read(ctx context.Context, tenant identity.TenantID, origin identityhttp.Origin, value string) string {
	if c == nil || len(value) == 0 || len(value) > maximumLocaleCookieWire || strings.ContainsAny(value, "\r\n") {
		return ""
	}
	bounded, cancel := context.WithTimeout(ctx, maximumLocaleCookieRead)
	defer cancel()
	aad, err := c.binding(tenant, origin)
	if err != nil {
		return ""
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(value)
	defer clear(wire)
	if err != nil {
		return ""
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil || sealed.KeyReference() != c.config.KeyReference {
		return ""
	}
	payload, err := c.crypto.Decrypt(bounded, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(payload)
	if err != nil || len(payload) <= localeCookieTimestampsSize || len(payload) > localeCookieTimestampsSize+64 || bounded.Err() != nil {
		return ""
	}
	issued := binary.BigEndian.Uint64(payload[:8])
	expires := binary.BigEndian.Uint64(payload[8:localeCookieTimestampsSize])
	now := c.clock.Now().Unix()
	// #nosec G115 -- now is checked positive first, and MaximumAge is validated positive at construction.
	if now <= 0 || issued == 0 || expires <= issued || expires-issued > uint64(c.config.MaximumAge/time.Second) || uint64(now) < issued || uint64(now) >= expires {
		return ""
	}
	locale := i18n.Locale(payload[localeCookieTimestampsSize:])
	if !slices.Contains(c.supported, locale) {
		return ""
	}
	return string(locale)
}
