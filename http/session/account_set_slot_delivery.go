package sessionhttp

import (
	"net/http"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// The caller must freshly admit this exact request-presented original bearer
// and its authoritative record before projecting enrollment custody. This does
// not authenticate, match a token to a record, or recover custody from receipts.
func renderAccountSetSlotCookie(slot uint8, original session.Token, admitted session.Session, at time.Time) (http.Cookie, error) {
	name, err := accountSetSlotCookieName(slot)
	if err != nil {
		return http.Cookie{}, err
	}
	spec, err := admitted.Bindings()
	if err != nil {
		return http.Cookie{}, err
	}
	lifetime, err := admitted.Lifetime(at)
	if err != nil {
		return http.Cookie{}, err
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: name, SameSite: http.SameSiteStrictMode})
	if err != nil {
		return http.Cookie{}, err
	}
	cookie, err := policy.Attributes(spec.Remember, at, lifetime.AbsoluteExpiresAt)
	if err != nil {
		return http.Cookie{}, err
	}
	value, err := original.Reveal()
	if err != nil {
		return http.Cookie{}, err
	}
	cookie.Value = value
	return cookie, nil
}
