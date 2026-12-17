package sessionhttp

import (
	"context"
	"net/http"
	"time"

	"github.com/faustbrian/go-identity/session"
)

type accountSetSlotDeliveryKey struct{}
type accountSetSlotDelivery struct {
	check  readDelivery
	cookie string
}

func protectAccountSetSlotDelivery(pipeline http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delivery := &accountSetSlotDelivery{}
		if r != nil {
			r = r.WithContext(context.WithValue(r.Context(), accountSetSlotDeliveryKey{}, delivery))
		}
		serveSessionCookiesChecked(pipeline, w, r, func() []string {
			if !delivery.check.committed || delivery.check.refused || delivery.check.status != http.StatusOK {
				return nil
			}
			return []string{delivery.cookie}
		}, &delivery.check)
	})
}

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
	judged, err := admitted.DeadlineInstant(at)
	var lifetime session.Lifetime
	if err == nil {
		lifetime, err = admitted.Lifetime(judged)
	}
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
