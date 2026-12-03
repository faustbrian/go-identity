package reference

import (
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// HTTPSessionCookieCacheConfiguration selects a non-authoritative encrypted
// companion for ordinary browser session GET. The graph borrows the existing
// EnvelopeKeys and uses its primary session service on a cache miss. The
// companion has a distinct host-only scope with the original's SameSite.
// Signout uses the original credential, primary, and stored synchronizer;
// successful signout clears the companion without making it an authority.
type HTTPSessionCookieCacheConfiguration struct {
	Codec              session.EncryptedCacheConfig
	Cookie             session.CookiePolicy
	MaximumCookieBytes int
}

func composeHTTPCookieCache(c StoreConfiguration, d ReferenceDependencies, primary *session.SessionService, original session.CookiePolicy) (*sessionhttp.GetCookieCacheConfig, error) {
	h := c.HTTPSession
	if h == nil || h.CompanionCache == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session_cookie_cache"}
	if h.Transport != session.CredentialCookie || !primary.Configured() || d.EnvelopeKeys == nil ||
		c.Session == nil || c.Session.Cache != nil || c.PasswordSignin == nil || c.PasswordSignin.Native.Transport != password.CookieSignin ||
		h.Refresh != nil || h.Enrichment != nil || h.Transfer != nil || h.AccountSelection || h.AccountSessions ||
		c.HTTPAnonymous != nil && c.HTTPAnonymous.Read {
		return nil, invalid
	}
	selected := *h.CompanionCache
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		return nil, invalid
	}
	codec, err := session.NewEncryptedCacheCodec(primary, crypto, selected.Codec)
	if err != nil {
		return nil, invalid
	}
	if _, err := session.NewCookieCache(codec, session.CookieCacheConfig{
		Credential: original, Cache: selected.Cookie, MaximumCookieBytes: selected.MaximumCookieBytes,
	}); err != nil {
		return nil, invalid
	}
	return &sessionhttp.GetCookieCacheConfig{
		Envelope: crypto, Codec: selected.Codec, Cookie: selected.Cookie, MaximumCookieBytes: selected.MaximumCookieBytes,
	}, nil
}
