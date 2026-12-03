package sessionhttp

import (
	"context"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// GetCookieCacheConfig selects an encrypted, non-authoritative companion for
// ordinary cookie GET. The handler constructs the codec with GetConfig.Sessions
// directly, so a cold read and the protected endpoints share the same primary.
// Envelope is borrowed trusted key custody; construction performs no IO.
type GetCookieCacheConfig struct {
	Envelope           *envelope.Service
	Codec              session.EncryptedCacheConfig
	Cookie             session.CookiePolicy
	MaximumCookieBytes int
}

type cookieCompanion struct {
	native  *session.CookieCache
	decoder *identityhttp.RequestDecoder
	name    string
}

func newCookieCompanion(c GetConfig) (*cookieCompanion, error) {
	if c.CompanionCache == nil {
		return nil, nil
	}
	if c.Transport != session.CredentialCookie || c.ReadOnly != nil || c.Anonymous != nil || c.Enrichment != nil || c.Transferred != nil || c.AccountSet != nil || !c.Sessions.Configured() {
		return nil, identityhttp.ErrInvalidInput
	}
	selected := *c.CompanionCache
	attributes, err := selected.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	codec, err := session.NewEncryptedCacheCodec(c.Sessions, selected.Envelope, selected.Codec)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	native, err := session.NewCookieCache(codec, session.CookieCacheConfig{
		Credential: c.Cookie, Cache: selected.Cookie, MaximumCookieBytes: selected.MaximumCookieBytes,
	})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	return &cookieCompanion{native: native, decoder: decoder, name: attributes.Name}, nil
}

func (c *cookieCompanion) decode(base func(*http.Request) (GetState, error)) func(*http.Request) (GetState, error) {
	return func(r *http.Request) (GetState, error) {
		state, err := base(r)
		if err != nil {
			return state, err
		}
		value, present, err := c.decoder.CookieBearer(r, c.name, identityhttp.HeaderOptional)
		if err != nil {
			return GetState{}, identityhttp.ErrInvalidInput
		}
		if present {
			state.companionValue = value.Token()
		}
		return state, nil
	}
}

type requestCookieCompanion struct {
	companion *cookieCompanion
	value     string
}

func (c requestCookieCompanion) Get(ctx context.Context, request session.GetRequest) (session.GetResult, error) {
	if c.value == "" {
		return c.companion.native.Get(ctx, request, nil)
	}
	return c.companion.native.Get(ctx, request, []string{c.value})
}

func (c *cookieCompanion) put(ctx context.Context, result session.GetResult) string {
	cookie, err := c.native.Put(ctx, result)
	if err != nil { // An optional projection never replaces successful primary admission.
		return ""
	}
	header, _ := cookie.HeaderValue()
	return header
}
